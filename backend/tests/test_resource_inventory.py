from types import SimpleNamespace

import pytest

from app import cloud_findings as cf, resource_inventory as ri, connections, vendor_api, cloud_sources
from app.connection_http import ConnectionFailure
from app.db import Alert, Asset, session_scope, utcnow

ACCOUNT = "123456789012"
ARM = "/subscriptions/11111111-1111-1111-1111-111111111111"
TIME = "2026-01-01T00:00:00Z"
SCOPES = {"aws_assets":"https://config.us-east-1.amazonaws.com",
          "azure_assets":"https://management.azure.com"+ARM,
          "gcp_assets":"https://cloudasset.googleapis.com/v1/projects/project-one"}


def source(provider):
    return SimpleNamespace(id=provider, name=provider, provider=provider, url=SCOPES.get(provider,""))


@pytest.mark.parametrize("provider",SCOPES)
def test_inventory_pagination_and_pinning(provider):
    cfg = source(provider)
    cfg.auth = "Bearer"
    cloud_sources.validate(cfg)
    cfg.url += ".elsewhere"
    with pytest.raises(ConnectionFailure):
        cloud_sources.validate(cfg)
    calls = []
    def request(method, path, body=None, params=None, json=None):
        expected = "more" if calls else None
        calls.append(path)
        token = None if expected else "more"
        if provider=="aws_assets":
            assert body.get("NextToken")==expected
            return {"Results":['{"id":1}'],"NextToken":token}
        if provider=="azure_assets":
            assert json["options"].get("$skipToken")==expected
            return {"data":[{}],"$skipToken":token}
        if path==":searchAllIamPolicies":
            return {"results":[]}
        assert params.get("pageToken")==expected
        return {"results":[{"name":"test"}],"nextPageToken":token}
    assert len(vendor_api.fetch(provider,request,False)[1])==2


@pytest.mark.parametrize("provider",SCOPES)
def test_inventory_then_reconcile_five_resource_families(client,monkeypatch,provider):
    cfg = source(provider)
    if provider=="aws_assets":
        findings = source("securityhub")
        rows = [dict(accountId=ACCOUNT,resourceName="shared",resourceType=t,arn="arn:aws:"+arn,awsRegion="us-east-1")
                for t,arn in [("AWS::S3::Bucket","s3:::logs"),("AWS::RDS::DBInstance",f"rds:us-east-1:{ACCOUNT}:db:orders"),
                              ("AWS::IAM::Role",f"iam::{ACCOUNT}:role/reader"),
                              ("AWS::NetworkFirewall::Firewall",f"network-firewall:us-east-1:{ACCOUNT}:firewall/edge"),
                              ("AWS::ElasticLoadBalancingV2::LoadBalancer",f"elasticloadbalancing:us-east-1:{ACCOUNT}:loadbalancer/app/web/123")]]
        raw = [{"Id":r["arn"],"ProductArn":"test","AwsAccountId":ACCOUNT,"Title":"Review","Severity":{"Label":"HIGH"},
                "UpdatedAt":TIME,"Resources":[{"Id":r["arn"]}]} for r in rows]
    elif provider=="azure_assets":
        findings = source("defendercloud")
        findings.url = cfg.url
        rows = [dict(id=ARM+"/resourceGroups/rg/providers/"+t+"/shared",name="shared",type=t)
                for t in ["Microsoft.Storage/storageAccounts","Microsoft.DocumentDB/databaseAccounts",
                          "Microsoft.Authorization/roleAssignments","Microsoft.Network/azureFirewalls","Microsoft.Network/loadBalancers"]]
        raw = [{"id":r["id"],"properties":{"alertDisplayName":"Review","severity":"High","timeGeneratedUtc":TIME,
                "resourceIdentifiers":[{"azureResourceId":r["id"].upper()}]}} for r in rows]
    else:
        findings = source("scc")
        findings.url = "https://securitycenter.googleapis.com/v2/projects/project-one"
        rows = [dict(assetType=t,displayName="shared",name="//"+t.split("/")[0]+"/"+path)
                for t,path in [("storage.googleapis.com/Bucket","logs"),
                               ("sqladmin.googleapis.com/Instance","projects/project-one/instances/orders"),
                               ("iam.googleapis.com/ServiceAccount","projects/project-one/serviceAccounts/123"),
                               ("compute.googleapis.com/Firewall","projects/project-one/global/firewalls/edge"),
                               ("compute.googleapis.com/ForwardingRule","projects/project-one/global/forwardingRules/web")]]
        raw = [{"finding":{"name":r["name"],"category":"Review","severity":"HIGH","eventTime":TIME,
                           "resourceName":r["name"]}} for r in rows]
    monkeypatch.setattr(connections,"transport",lambda *args: None)
    monkeypatch.setattr(vendor_api,"fetch",lambda *args, **kwargs: ("Generic",rows))
    inventory, values = connections.download(cfg,"unused")
    assert inventory and len(values)==5
    events = [cf.normalize(findings,item) for item in raw]
    with session_scope() as db:
        try:
            connections.persist(db,findings,False,{e.event_id:(e,data,None) for e,data,_ in events},utcnow())
            for _ in range(2):
                connections.persist(db,cfg,True,values,utcnow())
            db.flush()
            assets = set()
            for event,_,_ in events:
                alert = db.get(Alert,"EXT-"+connections.digest(findings.id+":"+event.event_id))
                assert alert.evidence["asset_match"]=="Matched"
                asset = db.get(Asset,alert.asset_id)
                assert not asset.managed and asset.software["cloud_keys"]==alert.evidence["cloud_keys"]
                assets.add(asset.id)
            assert len(assets)==5
        finally:
            db.rollback()


def test_scope_guards():
    assert not ri.aws_key(ACCOUNT,"arn:aws:iam::999999999999:role/reader")
    assert ri.aws_key(ACCOUNT,"arn:aws:s3:::logs")!=ri.aws_key("999999999999","arn:aws:s3:::logs")
    assert not ri.gcp_key("project-one","//compute.googleapis.com/projects/project-two/global/firewalls/web",None)
    with pytest.raises(ConnectionFailure):
        ri.normalize(source("azure_assets"),dict(id="/subscriptions/other/providers/Microsoft.Authorization/roleAssignments/a",
                     type="Microsoft.Authorization/roleAssignments",name="a"))
    with pytest.raises(ConnectionFailure):
        ri.page("azure_assets",lambda *a,**k:{"resultTruncated":"true","data":[]},100,None)

def test_scc_numeric_firewall_reference():
    findings = source("scc")
    findings.url = "https://securitycenter.googleapis.com/v2/projects/project-one"
    finding = dict(name="projects/123/sources/1/findings/test",category="Review",severity="HIGH",
                   eventTime=TIME,resourceName="//compute.googleapis.com/projects/123/global/firewalls/web")
    _, evidence, _ = cf.normalize(findings, {"finding":finding})
    assert evidence["cloud_keys"]==["gcp:project-one://compute.googleapis.com/projects/project-one/global/firewalls/web"]
    finding["resourceName"]="//compute.googleapis.com/projects/456/global/firewalls/web"
    assert cf.normalize(findings, {"finding":finding})[1]["cloud_keys"]==[]
