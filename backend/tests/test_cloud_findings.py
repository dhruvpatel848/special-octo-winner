from types import SimpleNamespace

import pytest

from app import cloud_findings as cf, vendor_api, connections
from app.connection_http import ConnectionFailure
from app.db import Alert, Asset, session_scope, utcnow

TIME="2026-01-02T01:02:03Z"


@pytest.mark.parametrize("provider",["securityhub","guardduty","defendercloud","scc"])
def test_paging(provider):
    calls=[]
    def request(method,path,body=None,params=None):
        i=len(calls)
        calls.append(path)
        if provider=="securityhub":
            assert method=="POST" and path=="/findings"
            assert body.get("NextToken")==("more" if i else None)
            return {"Findings":[{"Id":i}],"NextToken":None if i else "more"}
        if provider=="guardduty":
            if path.endswith("/get"):
                assert len(body["findingIds"])==1
                return {"findings":[{"id":body["findingIds"][0]}]}
            assert body["maxResults"]<=50 and "updatedAt" in body["findingCriteria"]["criterion"]
            assert body.get("nextToken")==("more" if i else None)
            return {"findingIds":[str(i)],"nextToken":None if i else "more"}
        if provider=="scc":
            assert path.endswith("/locations/global/findings")
            assert params.get("pageToken")==("more" if i else None)
            return {"listFindingsResults":[{"id":i}],"nextPageToken":None if i else "more"}
        if i:
            assert path.endswith("?next=more")
            return {"value":[{"id":2}]}
        return {"value":[{"id":1}],"nextLink":"https://management.azure.com/subscriptions/test"+path+"?next=more"}
    assert len(vendor_api.fetch(provider,request,False)[1])==2


def test_guardduty_fails_closed_on_missing_details():
    def request(method,path,body):
        return {"findings":[]} if path.endswith("/get") else {"findingIds":["1","2"]}
    with pytest.raises(ConnectionFailure):
        vendor_api.fetch("guardduty",request,False)


def test_resource_scope_and_multi_asset_reconciliation(client):
    account="123456789012"
    ids=["i-0123456789abcdef0","i-00000000000000000"]
    source=SimpleNamespace(id="test-hub",name="hub",provider="securityhub",url="https://securityhub.us-east-1.amazonaws.com")
    raw={"Id":"example","ProductArn":"test","AwsAccountId":account,"Title":"Example","Severity":{"Label":"CRITICAL"},
         "UpdatedAt":TIME,"Resources":[{"Id":f"arn:aws:ec2:us-east-1:{account}:instance/{vm}"} for vm in ids]}
    event,evidence,_=cf.normalize(source,raw)
    key1,key2=[cf.ec2_key(account,"us-east-1",vm) for vm in ids]
    def add(db,name,key):
        db.add(Asset(id="inv-test-"+name,software={"cloud_keys":[key]},hostname="shared",asset_type="test",category="cloud",environment="cloud"))
    with session_scope() as db:
        try:
            add(db,"wrong-account",cf.ec2_key("111111111111","us-east-1",ids[0]))
            add(db,"wrong-region",cf.ec2_key(account,"us-west-2",ids[0]))
            for _ in range(2):
                connections.persist(db,source,False,{event.event_id:(event,evidence,None)},utcnow())
            alert=db.query(Alert).filter_by(source="AWS Security Hub · hub").one()
            assert alert.asset_id is None and alert.evidence["asset_match"]=="Unmatched"
            add(db,"1",key1)
            add(db,"2",key2)
            cf.reconcile(db)
            db.flush()
            assert db.query(cf.CloudLink).filter_by(alert_id=alert.id).count()==2
            add(db,"3",key1)
            cf.reconcile(db)
            assert alert.asset_id=="inv-test-2"
            add(db,"4",key2)
            cf.reconcile(db)
            assert alert.asset_id is None and alert.evidence["asset_match"]=="Ambiguous"
            assert db.query(cf.CloudLink).filter_by(alert_id=alert.id).count()==0
        finally:
            db.rollback()


def test_foreign_subscription_and_project_do_not_link():
    source=SimpleNamespace(provider="defendercloud",url="https://management.azure.com/subscriptions/one")
    rid="/subscriptions/two/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/server"
    _,evidence,_=cf.normalize(source,{"id":"x","properties":{"alertDisplayName":"x","severity":"High",
        "timeGeneratedUtc":TIME,"resourceIdentifiers":[{"azureResourceId":rid}]}})
    assert evidence["cloud_keys"]==[]
    source=SimpleNamespace(provider="scc",url="https://securitycenter.googleapis.com/v2/projects/project-one")
    _,evidence,_=cf.normalize(source,{"finding":{"name":"x","category":"x","severity":"HIGH","eventTime":TIME,
        "resourceName":"//compute.googleapis.com/projects/project-two/zones/a/instances/vm"}})
    assert evidence["cloud_keys"]==[]


def test_native_gcp_instance_number(client):
    source=SimpleNamespace(id="test-scc",name="scc",provider="scc",url="https://securitycenter.googleapis.com/v2/projects/project-one")
    raw={"finding":{"name":"projects/123/sources/12/locations/global/findings/f","category":"Exposure",
                    "severity":"HIGH","eventTime":TIME,
                    "resourceName":"//compute.googleapis.com/projects/123/zones/zone-a/instances/555"}}
    event,evidence,_=cf.normalize(source,raw)
    with session_scope() as db:
        try:
            db.add(Asset(id="gcp-vm-test-native",asset_type="GCP Compute VM",category="cloud",environment="cloud",
                         software={"project":"project-one","zone":"zone-a","instance_id":"555"},hostname="server"))
            connections.persist(db,source,False,{event.event_id:(event,evidence,None)},utcnow())
            alert=db.query(Alert).filter_by(source="Google Security Command Center · scc").one()
            assert alert.asset_id=="gcp-vm-test-native"
        finally:
            db.rollback()
