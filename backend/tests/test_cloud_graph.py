from types import SimpleNamespace
import pytest

from app import cloud_graph as cg, resource_inventory as ri, connections
from app.connection_http import PermissionDenied, ConnectionFailure
from app.db import Asset, session_scope, utcnow


def node(cfg, row, ident):
    return {"id":ident,"software":{"cloud_facts":cg.facts(cfg,row),"cloud_keys":ri.normalize(cfg,row)["_cloud_keys"]}}


def test_aws_policy_exact_scope_and_duplicate():
    cfg = SimpleNamespace(provider="aws_assets",url="https://config.us-east-1.amazonaws.com")
    base = dict(accountId="123456789012",awsRegion="us-east-1",resourceName="common")
    bucket = dict(**base,resourceType="AWS::S3::Bucket",arn="arn:aws:s3:::logs")
    stmt = dict(Action=["s3:ListBucket"],Effect="Allow",Resource=[bucket["arn"],"*"],Condition={"x":"y"})
    role = dict(**base,resourceType="AWS::IAM::Role",arn="arn:aws:iam::123456789012:role/viewer",
                configuration={"rolePolicyList":[{"policyDocument":{"Statement":[stmt,dict(stmt,Effect="Deny")]}}]})
    def nodes():
        return [node(cfg,role,"role"),node(cfg,bucket,"logs"),node(cfg,dict(bucket,accountId="999999999999"),"foreign")]
    edges,paths = cg.project(nodes())
    assert len(edges)==1 and edges[0]["target"]=="logs" and "conditional" in edges[0]["detail"] and not paths
    ambiguous = nodes()+[node(cfg,bucket,"copy")]
    assert not cg.project(ambiguous)[0] and ambiguous[0]["cloud"]["unresolved"]==1


def test_azure_identity_and_role_scope():
    base = "/subscriptions/one/resourceGroups/rg/providers/"
    cfg = SimpleNamespace(provider="azure_assets",url="https://management.azure.com/subscriptions/one")
    identity = "Microsoft.ManagedIdentity/userAssignedIdentities"
    target = "Microsoft.Storage/storageAccounts"
    assignment = "Microsoft.Authorization/roleAssignments"
    rows = [dict(type=identity,id=base+identity+"/reader",properties={"principalId":"abc"}),
            dict(type=target,id=base+target+"/logs"),
            dict(type=assignment,id=base+assignment+"/1",properties={"principalId":"ABC","roleDefinitionId":"roles/role",
                  "scope":base+target+"/logs","condition":"conditional"})]
    edges,_ = cg.project([node(cfg,dict(r,name="same"),str(i)) for i,r in enumerate(rows)])
    assert [(e["source"],e["target"]) for e in edges]==[("0","2"),("2","1")]
    assert all("conditional" in e["detail"] for e in edges)


def test_gcp_iam_pagination_and_denied():
    items = [{"name":"//storage.googleapis.com/logs","assetType":"storage.googleapis.com/Bucket"}]
    def request(method,path,params):
        assert method=="GET" and path==":searchAllIamPolicies"
        if "pageToken" not in params:
            return {"nextPageToken":"next"}
        return {"results":[{"resource":items[0]["name"],"policy":{"bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}}]}
    cfg = SimpleNamespace(provider="gcp_assets",url="https://cloudasset.googleapis.com/v1/projects/project-one")
    cg.enrich_iam(request,items,False)
    assert cg.facts(cfg,items[0])["exposure"]==["allUsers · roles/storage.objectViewer"]
    def denied(*args,**kwargs):
        raise PermissionDenied()
    cg.enrich_iam(denied,items,False)
    fact = cg.facts(cfg,items[0])
    assert not fact["exposure"] and "unavailable" in fact["grants"][0]
    with pytest.raises(ConnectionFailure):
        cg.enrich_iam(lambda *a,**k:{"nextPageToken":"loop"},items,False)


def test_refresh_removes_cloud_edges_and_omits_raw_config(client,monkeypatch):
    cfg = SimpleNamespace(id="source-one",name="source-one",provider="gcp_assets",url="https://cloudasset.googleapis.com/v1/projects/project-one")
    prefix = "//compute.googleapis.com/projects/project-one/global/"
    backend = dict(name=prefix+"backendServices/service",assetType="compute.googleapis.com/BackendService")
    rule = dict(name=prefix+"forwardingRules/front",assetType="compute.googleapis.com/ForwardingRule",
                versionedResources=[dict(version="v1",resource={"loadBalancingScheme":"EXTERNAL","private":"sensitive",
                  "backendService":"https://www.googleapis.com/compute/v1/projects/project-one/global/backendServices/service"})])
    rows = [rule,backend]
    monkeypatch.setattr(connections,"transport",lambda *args:None)
    monkeypatch.setattr(connections.vendor_api,"fetch",lambda *a,**k:("Generic",rows))
    with session_scope() as db:
        def sync():
            inventory,values = connections.download(cfg,"unused")
            connections.persist(db,cfg,inventory,values,utcnow())
            nodes = [a.to_dict() for a in db.query(Asset).filter(Asset.software["cloud_facts"]["source"].as_string()==cfg.id)]
            assert "sensitive" not in str(nodes)
            return cg.project(nodes)
        try:
            for _ in range(2):
                edges,paths = sync()
                assert len(edges)==len(paths)==1 and paths[0]["steps"]==["routes to"]
            rows.pop()
            assert sync()==([],[])
        finally:
            db.rollback()
