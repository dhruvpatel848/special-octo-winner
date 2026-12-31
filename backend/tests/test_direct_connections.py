import secrets
from datetime import timedelta
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet
from fastapi import HTTPException

from app import connections as c, connection_http as http, vendor_api
from app.access import User, access, digest
from app.db import Asset, session_scope, utcnow


@pytest.fixture
def api(client, monkeypatch):
    keys = {role:secrets.token_urlsafe(32) for role in ("admin","operator")}
    monkeypatch.setattr(access,"users",{k:User(k,k,digest(v)) for k,v in keys.items()})
    monkeypatch.setattr(access,"production",True)
    monkeypatch.setattr(access,"passwords",False)
    monkeypatch.setattr(access,"origin","http://testserver")
    monkeypatch.setenv("AEGIS_INTEGRATION_KEY",Fernet.generate_key().decode())

    def call(path="", data=None, role="admin"):
        return client.request("POST" if path and "/quality?" not in path else "GET","/api/integrations/connections"+path,
                              json=data, headers={"Authorization":"Bearer "+keys[role]})
    yield call
    with session_scope() as db:
        db.query(c.Source).delete()


def test_connection_lifecycle(api, monkeypatch):
    secret = secrets.token_urlsafe()
    config = dict(name="Device inventory", provider="netbox", url="https://netbox.example.org",
                  username="", auth="Token", secret=secret, interval=10, enabled=True)
    def provider(url, method, headers, data, timeout):
        assert url.startswith(config["url"]+"/api/dcim/devices/")
        assert headers["Authorization"] == "Token "+secret and method=="GET"
        return {"results":[{"id":123,"name":"inventory-test-host"}]}
    monkeypatch.setattr(http,"exchange",provider)
    assert api(role="operator").status_code==403
    assert api("/save",config,"operator").status_code==403
    bad=api("/test",{**config,"interval":-1})
    assert bad.status_code==422 and secret not in bad.text
    assert api("/test",config).json()=={"count":1}
    assert not api().json()["connections"]
    saved=api("/save",config).json()
    key=saved["id"]
    assert secret not in api().text and "credential" not in saved
    assert (key,1) in c.due()
    with session_scope() as db:
        assert secret not in db.get(c.Source,key).credential
    assert c.sync(key,1,"scheduler",True)["count"]==1
    assert not c.due()
    edit = {**config,"id":key,"revision":1,"secret":""}
    assert api("/save",{**edit,"url":"https://changed.example.org"}).status_code==400
    assert api("/save",edit).status_code==200
    assert api("/save",edit).status_code==409
    assert api(f"/{key}/sync?revision=2").status_code==200
    with session_scope() as db:
        assert db.query(Asset).filter_by(hostname="inventory-test-host").count()==1
        db.get(c.Source,key).next_run = utcnow()-timedelta(seconds=1)
    assert (key,2) in c.due()

    def pause_during_request(*args):
        with pytest.raises(HTTPException) as err:
            c.sync(key,2,"scheduler")
        assert err.value.status_code==409
        c.action(key,"pause",2,SimpleNamespace(state=SimpleNamespace(principal="admin")))
        return {"results":[{"id":123,"name":"must-not-persist"}]}
    monkeypatch.setattr(http,"exchange",pause_during_request)
    assert api(f"/{key}/sync?revision=2").status_code==409
    assert not c.due()
    with session_scope() as db:
        assert not db.query(Asset).filter_by(hostname="must-not-persist").first()
        db.query(Asset).filter_by(hostname="inventory-test-host").delete()
    assert api(f"/{key}/resume?revision=3").status_code==200
    assert (key,4) in c.due()
    monkeypatch.setattr(http,"exchange",lambda *args:{"unexpected":secret})
    assert api(f"/{key}/sync?revision=4").status_code==502
    assert secret not in api().text and api().json()["connections"][0]["error"]
    details=api().json()["connections"][0]
    assert details["state"]=="Failed" and details["failures"]==1 and details["failed_since"]
    assert not details["reports_alerts"]
    with session_scope() as db:
        current = db.get(c.Source,key)
        before = current.last_success
        health = c.collection_summary(db,utcnow())[0]
        assert health["state"]=="Failed" and health["failures"]==1 and health["failed_since"]
        assert secret not in str(health) and config["url"] not in str(health)
    monkeypatch.setattr(http,"exchange",provider)
    assert api(f"/{key}/sync?revision=4").status_code==200
    with session_scope() as db:
        current = db.get(c.Source,key)
        assert current.last_success > before
        assert c.collection_summary(db,utcnow())[0]["failures"]==0
        assert current.collection_status(current.last_success+timedelta(minutes=20))=="Stale"
        db.query(Asset).filter_by(hostname="inventory-test-host").delete()
    assert api(f"/{key}/delete?revision=4").status_code==200
    with session_scope() as db:
        assert db.get(c.CollectionState,key) is None
    assert not api().json()["connections"]


@pytest.mark.parametrize("provider,reply",[
    ("servicenow",{"result":[{"sys_id":{"value":"abc"},"name":{"value":"server"}}]}),
    ("netbox",{"results":[{"id":1,"name":"appliance"}]}),
    ("intune",{"value":[{"id":"id1","deviceName":"endpoint"}]}),
    ("defender",{"value":[{"id":"def","title":"Review","severity":"high","category":"Other"}]}),
    ("elastic",{"hits":{"hits":[{"fields":{"kibana.alert.uuid":["1"],"kibana.alert.rule.name":["Review"],
                                             "kibana.alert.severity":["high"]}}]}}),
    ("xsoar",{"total":1,"data":[{"id":"1","name":"Review","type":"test","severity":2}]}),
])
def test_adapters(monkeypatch,provider,reply):
    monkeypatch.setattr(c,"transport",lambda *args:lambda *a,**kw:reply)
    inventory,values=c.download(SimpleNamespace(provider=provider),"unused")
    assert len(values)==1 and inventory==(provider in ("servicenow","netbox","intune"))


def test_graph_pagination_and_oauth(monkeypatch):
    urls=[]
    def endpoint(url,method,headers,data,timeout):
        urls.append(url)
        if len(urls)==1:
            assert url.startswith("https://login.microsoftonline.com/") and method=="POST"
            return {"access_token":"short-lived"}
        assert headers["Authorization"]=="Bearer short-lived"
        if len(urls)==2:
            return {"value":[{"id":"a","deviceName":"A"}],
                    "@odata.nextLink":"https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=abc"}
        return {"value":[{"id":"b","deviceName":"B"}]}
    monkeypatch.setattr(http,"exchange",endpoint)
    cfg=SimpleNamespace(provider="intune",auth="Microsoft OAuth",url="https://graph.microsoft.com",username="tenant/client")
    assert len(c.download(cfg,"credential")[1])==2
    assert len(urls)==3
    with pytest.raises(ValueError):
        vendor_api.fetch("defender",lambda *a,**kw:{"value":[],"@odata.nextLink":"https://evil.example.org/next"},False)


def test_asset_quality(api,monkeypatch):
    secret=secrets.token_urlsafe()
    config=dict(name="Review coverage",provider="defender",url="https://graph.microsoft.com",
                username="",auth="Bearer",secret=secret,interval=10,enabled=False)
    monkeypatch.setattr(http,"exchange",lambda *a:{"value":[]})
    key=api("/save",config).json()["id"]
    path=f"/{key}/quality?revision=1"
    assert api(path,role="operator").status_code==403
    assert api(path+"9").status_code==409
    assert api().json()["connections"][0]["reports_alerts"]
    with session_scope() as db:
        aid=f"quality-{key}"
        db.add(Asset(id=aid,hostname=aid,category="server",asset_type="device",environment="it"))
        samples=[(aid,{}),("deleted-asset",{}),(None,{"asset_match":"Ambiguous"}),
                 (None,{"host":secret}),(None,{"cloud_keys":[secret]})]+[(None,{})]*10
        for i,(asset_id,evidence) in enumerate(samples):
            db.add(c.Alert(id=f"EXT-{key}-{i}",ts=utcnow(),rule="quality",title=secret,
                           severity="high",confidence=0,asset_id=asset_id,tactic="",technique="",
                           evidence={"connection_id":key,**evidence}))
    try:
        response=api(path)
        assert response.status_code==200 and secret not in response.text
        result=response.json()
        assert result["counts"]==dict(linked=1,removed=1,ambiguous=1,unmatched=2,missing=10)
        assert len(result["recent"])==10
        other=api("/save",{**config,"name":"Other coverage"}).json()["id"]
        assert not any(api(f"/{other}/quality?revision=1").json()["counts"].values())
    finally:
        with session_scope() as db:
            db.query(c.Alert).filter(c.Alert.id.like(f"EXT-{key}-%")).delete()
            db.query(Asset).filter_by(id=aid).delete()


def test_transport_guards():
    for ip in ("127.0.0.1","169.254.169.254","0.0.0.0"):
        with pytest.raises(http.ConnectionFailure):
            http.resolve(ip,443)
    for url in ("http://example.com","https://secret@example.com","https://example.com/foo?key=x"):
        with pytest.raises(http.ConnectionFailure):
            http.validate_url(url,"netbox")
    with pytest.raises(http.ConnectionFailure):
        http.validate_url("https://example.com","defender")


GUID="12345678-1234-1234-1234-123456789abc"
ARM="https://management.azure.com/subscriptions/"+GUID
SENTINEL=ARM+"/resourceGroups/security/providers/Microsoft.OperationalInsights/workspaces/operations"
TEST_CASES=[
    ("azure",ARM,"Microsoft OAuth",GUID+"/"+GUID,"vm-inventory"),
    ("sentinel",SENTINEL,"Microsoft OAuth",GUID+"/"+GUID,"Sentinel finding"),
    ("gcp","https://compute.googleapis.com/compute/v1/projects/tenant-123","Service account",
     "reader@tenant-123.iam.gserviceaccount.com","gce-inventory"),
    ("aws","https://ec2.us-east-1.amazonaws.com","AWS Signature V4","AKIA"+"X"*16,"ec2-inventory"),
    ("splunk","https://splunk.example.org:8089","Bearer","","Triggered review"),
    ("wazuh","https://index.example.org:9200","Basic","analyst","Wazuh finding"),
    ("crowdstrike","https://api.eu-1.crowdstrike.com","Falcon OAuth","client-id","Falcon finding"),
]


@pytest.mark.parametrize("provider,url,auth,username,title",TEST_CASES)
def test_scheduled_vendor_sync(api,monkeypatch,provider,url,auth,username,title):
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    from urllib.parse import parse_qs
    from app.db import Alert
    import json
    import base64
    secret=secrets.token_urlsafe(30)
    if provider=="gcp":
        secret=rsa.generate_private_key(public_exponent=65537,key_size=2048).private_bytes(
            serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode()
    form=dict(name=provider,provider=provider,auth=auth,username=username,url=url,interval=3,enabled=True,secret=secret)
    calls=[]
    def endpoint(target,method,headers,data,timeout):
        calls.append(target)
        if target.startswith("https://login.microsoftonline.com/") or target.endswith("/oauth2/token"):
            params=parse_qs(data.decode())
            assert params["client_secret"]==[secret]
            if provider!="crowdstrike":
                assert params["scope"]==["https://management.azure.com/.default"]
            return {"access_token":"short-token"}
        if target=="https://oauth2.googleapis.com/token":
            assert parse_qs(data.decode())["assertion"]
            return {"access_token":"short-token","expires_in":3600,"token_type":"Bearer"}
        assert target.startswith(url+"/")
        if provider in ("azure","gcp","sentinel","crowdstrike"):
            assert headers["Authorization"]=="Bearer short-token"
        if provider=="aws":
            assert headers["Authorization"].startswith("AWS4-HMAC-SHA256 Credential="+username)
            assert parse_qs(data.decode())["Action"]==["DescribeInstances"]
            return b"""<DescribeInstancesResponse><requestId>abc</requestId><reservationSet><item>
                <instancesSet><item><instanceId>i-abc</instanceId><privateDnsName>ec2-inventory</privateDnsName>
                </item></instancesSet></item></reservationSet></DescribeInstancesResponse>"""
        if provider=="azure":
            assert method=="GET" and "/Microsoft.Compute/virtualMachines?" in target
            return {"value":[{"id":"/vm/one","name":title,"location":"westus","properties":{"vmId":"vm-1"}}]}
        if provider=="gcp":
            assert method=="GET" and "/aggregated/instances?" in target
            return {"items":{"zones/a":{"instances":[{"id":"123","name":title,"machineType":"type/n2"}]}}}
        if provider=="sentinel":
            assert method=="GET" and "/Microsoft.SecurityInsights/incidents?" in target
            return {"value":[{"name":"inc-1","properties":{"title":title,"severity":"High","incidentNumber":12}}]}
        if provider=="splunk":
            assert headers["Authorization"]=="Bearer "+secret
            assert "/services/alerts/fired_alerts/-?" in target
            return {"paging":{"total":1},"entry":[{"name":title,"content":{"sid":"s-1","severity":"5"}}]}
        if provider=="wazuh":
            assert headers["Authorization"]=="Basic "+base64.b64encode(("analyst:"+secret).encode()).decode()
            assert target.endswith("/wazuh-alerts-*/_search") and "range" in json.loads(data)["query"]
            return {"hits":{"hits":[{"_source":{"id":"x1","rule":{"id":"6","level":10,"description":title}}}],"total":1}}
        assert target.endswith("/alerts/combined/alerts/v1") and "created_timestamp" in json.loads(data)["filter"]
        return {"resources":[{"composite_id":"falcon-1","name":title,"severity":75,"confidence":85}]}

    monkeypatch.setattr(http,"exchange",endpoint)
    assert api("/test",form).json()=={"count":1}
    assert api().json()["connections"]==[]
    saved=api("/save",form).json()
    assert secret not in str(saved)
    key=saved["id"]
    assert (key,1) in c.due()
    assert c.sync(key,1,"scheduler",True)=={"count":1}
    assert api(f"/{key}/sync?revision=1").status_code==200
    assert len(calls) >= 4 and not c.due()
    with session_scope() as db:
        if provider in ("aws","gcp","azure"):
            records=db.query(Asset).filter_by(hostname=title)
            assert records.one().managed is False
        else:
            records=db.query(Alert).filter_by(title=title)
            assert records.one().severity=="high"
        records.delete()
    monkeypatch.setattr(http,"exchange",lambda *args: (_ for _ in ()).throw(http.ConnectionFailure("Access denied.")))
    assert api("/test",form).status_code==400
    assert api(f"/{key}/sync?revision=1").status_code==502
    status=api().json()["connections"][0]
    assert status["last_success"] and status["next_run"] and status["error"]=="Access denied."


@pytest.mark.parametrize("provider,url,auth,username,title", TEST_CASES[:4]+TEST_CASES[-1:])
def test_reject_cloud_credential_redirection(api,monkeypatch,provider,url,auth,username,title):
    attempted=[]
    monkeypatch.setattr(http,"exchange",lambda *args:attempted.append(True))
    form=dict(name=provider,provider=provider,auth=auth,username=username,url="https://other.example.org",
              interval=5,enabled=True,secret=secrets.token_urlsafe())
    assert api("/test",form).status_code==400
    assert not attempted


@pytest.mark.parametrize("provider",["azure","sentinel","crowdstrike","aws","gcp","wazuh","splunk"])
def test_vendor_pagination(provider):
    calls=[]
    def send(method,path,params=None,json=None):
        i=len(calls)
        calls.append(path)
        assert i<=1
        if provider in ("azure","sentinel"):
            if i:
                assert path.endswith("?$skiptoken=next")
            data={"value":[{"properties":{},"id":str(i),"name":"a","location":"eastus"}]}
            if not i:
                data["nextLink"]=(ARM if provider=="azure" else SENTINEL)+path+"?$skiptoken=next"
            return data
        if provider=="crowdstrike":
            assert json.get("after")==("next" if i else None)
            return {"resources":[{"id":i}],"meta":{"pagination":{} if i else {"after":"next"}}}
        if provider=="aws":
            assert params.get("NextToken")==("next" if i else None)
            return {"Reservations":[{"Instances":[{"InstanceId":str(i)}]}],"NextToken":None if i else "next"}
        if provider=="gcp":
            assert params.get("pageToken")==("next" if i else None)
            return {"items":{"zones/a":{"instances":[{"name":"vm","id":i,"machineType":"a"}]}},
                    "nextPageToken":None if i else "next"}
        if provider=="wazuh":
            assert json["from"]==i
            return {"hits":{"total":{"value":2,"relation":"eq"},"hits":[{"_source":{"id":i}}]}}
        assert params["offset"]==i
        return {"entry":[{"name":str(i),"content":{"severity":4,"sid":"shared"}}],"paging":{"total":2}}
    _,items=vendor_api.fetch(provider,send,False)
    assert len(items)==2 and len(calls)==2
    if provider=="splunk":
        assert items[0]["result"]["event_id"]!=items[1]["result"]["event_id"]


def test_throttle_resumes_from_fixed_window(api, monkeypatch):
    config = dict(name="Throttle check", provider="netbox", url="https://netbox.example.org",
                  username="", auth="Token", secret=secrets.token_urlsafe(), interval=1, enabled=True)
    monkeypatch.setattr(http,"exchange",lambda *args:{"results":[]})
    key=api("/save",config).json()["id"]
    attempts=[]
    def download(row, secret, since):
        attempts.append(since)
        if len(attempts)==1:
            raise http.RateLimited("720")
        return True, {}
    monkeypatch.setattr(c,"download",download)
    start=utcnow()
    assert api(f"/{key}/sync?revision=1").status_code==502
    with session_scope() as db:
        row=db.get(c.Source,key)
        assert row.next_run>=start+timedelta(seconds=720)
        assert row.last_success is None
        row.next_run=utcnow()
    assert c.sync(key,1,"scheduler",True)=={"count":0}
    assert attempts[0]==attempts[1]
    with session_scope() as db:
        assert db.get(c.CollectionState,key).failures==0
    assert api(f"/{key}/delete?revision=1").status_code==200
