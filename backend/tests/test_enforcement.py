"""Workspace to provider-boundary tests with ephemeral credentials and intercepted HTTP."""
import json
import secrets
import sqlite3
import time

import pytest
from archive_fixture import StorageAPI, CONFIG
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app import enforcement as console, gcp_accounts
from app.access import WorkspaceUser, digest
from app.db import session_scope
from app.defence.storage import Storage
from test_gcp_pilot import google_api, rehearsal, signing_key
from test_resource_access import resources
from test_oidc import provider

BASE = "/api/enforcement"


def test_reusable_approval_checklists(client, setup, monkeypatch):
    actors, body, f = setup
    monkeypatch.setattr(console, "dispatch_enabled", lambda: False)
    first, _, call = exercise(client, setup)
    first("owner", "reject", reason="Reopen with change checks")
    data = {"name":"Service review", "steps":["Check ticket", "Check recovery owner"]}
    call("ops", "/templates", data, 403)
    call("owner", "/templates", data, 403)
    for steps in ([], [" "], ["a", " A "], ["a\nb"], ["X"*161], [str(i) for i in range(13)]):
        call("admin", "/templates", {**data, "steps":steps}, 422)
    template = call("admin", "/templates", data)
    call("admin", "/templates", {**data, "name":" SERVICE Review "}, 409)
    def state(who):
        return client.get(BASE, headers=actors[who]).json()
    assert state("admin")["can_manage"] and not state("ops")["can_manage"]
    assert state("ops")["templates"] == [template]
    assert state("other")["templates"] == []
    def start(status=200):
        return call("ops", "/step", dict(scope=body["scope"], action="request", template_id=template["id"]), status)
    case = start()
    assert case["checklist"] == template
    def decide(who, status=200, **extra):
        return call(who, "/step", dict(scope=body["scope"], case_id=case["id"],
            confirm=body["project"], revision=f.compute.revision, action="approve", **extra), status)
    call("owner", "/step", dict(scope=body["scope"], action="reject", case_id=case["id"], reason="Retry"))
    case = start()
    retire = f"/templates/{template['id']}/retire"
    call("security", retire, {}, 403)
    call("admin", retire, {})
    call("admin", retire, {}, 409)
    replacement = call("admin", "/templates", {**data, "steps":["Other"]})
    console.migrate()
    assert state("ops")["templates"] == [replacement]
    assert state("owner")["scopes"][0]["case"]["checklist"] == template
    f.policy.publish(case, f.rehearsal.now[0], f.compute.revision, value=True, labels={"private_route":"primary"})
    f.health.publish(case, f.rehearsal.now[0], f.compute.revision, value=True,
                     labels={"fallback_ready":"true","fallback_route":"fallback"})
    call("ops", "/step", dict(scope=body["scope"], action="verify", case_id=case["id"]))
    for steps in ([], data["steps"][:1], data["steps"][::-1], replacement["steps"]):
        decide("security", 409, attested=steps)
    assert decide("security", attested=data["steps"])["status"] == "observing"
    decide("owner", 409)
    assert decide("owner", attested=data["steps"])["status"] == "authorized"
    audit = client.get(BASE+"/audit", headers=actors["admin"]).json()["events"]
    assert {entry["actor"] for entry in audit if entry["event"] == "approve"
            and entry["data"]["event"]["attested"] == data["steps"]} == {"security","owner"}
    call("ops", "/step", dict(scope=body["scope"], action="execute", case_id=case["id"],
                               confirm=body["project"], revision=f.compute.revision), 409)
    call("owner", "/step", dict(scope=body["scope"], action="reject", case_id=case["id"], reason="Done"))
    start(409)
    assert not f.compute.requests


@pytest.fixture
def setup(google_api, provider, resources, monkeypatch, tmp_path):
    f = google_api
    monkeypatch.setattr(console, "dispatch_enabled", lambda: True)
    f.archive = StorageAPI()
    monkeypatch.setattr(console.gcp_archive, "Google", lambda: f.archive)
    monkeypatch.setattr(console, "storage", lambda: Storage(tmp_path/"console.db", None))
    console.migrate()
    console.migrate()
    actors = {"admin":provider[2]}
    with session_scope() as db:
        for name in ["ops", "security", "owner", "other"]:
            token = secrets.token_urlsafe(36)
            actors[name] = {"Authorization": "Bearer " + token}
            db.add(WorkspaceUser(principal=name, role="operator" if name=="ops" else "approver",token_hash=digest(token)))
    monkeypatch.setattr(gcp_accounts, "account_email", lambda *_: "read-only@owned-project-1.iam.gserviceaccount.com")
    model = f.compute
    monkeypatch.setattr(gcp_accounts, "discover", lambda *_: {
        "project_number":"123456",
        "instances":[dict(id="1001",asset_id="scope-a",name="pilot-vm",zone="us-central1-a",
                          interfaces=[dict(name="nic0",network="pilot-vpc")],
                          service_accounts=[model.spec["target_service_account"]])],
        "policies":[dict(id="2001",name=model.spec["policy"],networks=["pilot-vpc"],
                         fingerprint=model.revision,rules=model.spec["rules"])]})
    pem = rsa.generate_private_key(public_exponent=65537,key_size=2048).private_bytes(
        serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode()
    body = dict(scope="scope-1", project="owned-project-1", instance="1001", policy="2001",
                account="discovery",revision=1,nic="nic0",ticket="CHANGE-1",priority=100,operator="ops",
                approvers=["security","owner"],primary="10.20.10.0/24",fallback="10.20.11.0/24",
                accounts=f.enrollment["accounts"],source="delegator@owned-project-1.iam.gserviceaccount.com",
                key=pem,start=int(time.time())-20,end=int(time.time())+900,alert="scope-one")
    yield actors,body,f
    with session_scope() as db:
        db.query(WorkspaceUser).filter(WorkspaceUser.principal.in_(list(actors)[1:])).delete()


def exercise(client, setup, dual=True):
    actors, body, f = setup
    if not dual:
        body["approvers"]=["security"]
    def call(name, route, payload, status=200):
        res=client.post(BASE+route,headers=actors[name],json=payload)
        assert "PRIVATE KEY" not in res.text
        assert res.status_code==status, res.text
        return res.json()
    call("ops","/preview",body,403)
    call("ops","/archive",CONFIG,403)
    call("admin","/archive",CONFIG)
    call("admin","/preview",{**body,"extra":body["key"]},422)
    preview=call("admin","/preview",body)
    assert not f.compute.requests
    call("admin","/register",dict(boundary=body,digest=preview["digest"]))
    assert not client.get(BASE,headers=actors["other"]).json()["scopes"]
    assert b"PRIVATE KEY" not in console.storage().path.read_bytes()
    initial=call("ops","/step",dict(scope="scope-1",action="request"))
    def step(name,action,status=200,**extra):
        return call(name,"/step",dict(scope="scope-1",case_id=initial["id"],action=action,
                                         confirm=body["project"],revision=f.compute.revision,**extra),status)
    def observe(case, public, healthy, route="primary"):
        f.policy.publish(case, f.rehearsal.now[0],f.compute.revision,value=public,labels={"private_route":route})
        f.health.publish(case, f.rehearsal.now[0],f.compute.revision,value=healthy,
                         labels={"fallback_ready":"true","fallback_route":"fallback"})
        return step("ops","verify")
    step("other","approve",403)
    step("ops","approve",403)
    step(body["approvers"][0],"approve",409)
    observe(initial,True,True)
    return step,observe,call


@pytest.mark.parametrize("dual", [True,False])
def test_workspace_enforcement(client,setup,dual):
    actors,body,f=setup
    step,observe,call=exercise(client,setup,dual)
    step("security","approve")
    if dual:
        step("ops","execute",409)
        step("owner","approve")
    step("owner","execute",403)
    case=step("ops","execute")
    assert case["status"]=="verifying"
    f.rehearsal.advance(31)
    case=observe(case,False,not dual)
    if dual:
        assert case["status"]=="rollback_available"
        case=step("ops","recover")
        f.rehearsal.advance(31)
        case=observe(case,False,True,"fallback")
    assert case["status"]==("rolled_back" if dual else "verified")
    report=client.get("/api/soc/workbench?alert_id=scope-one",headers=actors["admin"]).json()
    assert report["outcomes"][0]["status"]==case["status"]
    assert report["outcomes"][0]["revision"]==case["effect_revision"]
    assert report["warnings"]
    assert not client.get("/api/soc/workbench?alert_id=scope-two",headers=actors["admin"]).json()["outcomes"]
    audit=client.get(BASE+"/audit",headers=actors["admin"]).json()
    assert len(audit["head"])==64
    versions=[r["data"]["version"] for r in audit["events"] if r["event"]=="snapshot"]
    assert versions==([2,1] if dual else [1])
    with pytest.raises(sqlite3.IntegrityError), console.storage().transaction() as db:
        db.execute("DELETE FROM journal")
    assert "PRIVATE KEY" not in json.dumps(audit)


def test_rejection_stop_revocation(client,setup,resources):
    actors,body,f=setup
    step,observe,call=exercise(client,setup)
    assert step("owner","reject",reason="Ticket withdrawn")["status"]=="cancelled"
    step("ops","execute",409)
    step("ops","request")
    save=resources[0]
    assert save("user:ops",assets=["scope-b"],remediation=["scope-b"]).status_code==200
    assert not client.get(BASE,headers=actors["ops"]).json()["scopes"]
    step("ops","request",403)
    stop=dict(confirm="STOP",reason="Test halt")
    call("security","/stop",stop,403)
    call("admin","/stop",stop)
    console.migrate()
    state=client.get(BASE,headers=actors["admin"]).json()
    assert state["frozen"] and state["scopes"][0]["case"]["status"]=="cancelled"
    assert not f.compute.requests


def test_dispatch_rechecks_discovery(client, setup, monkeypatch):
    _, _, f = setup
    step, _, _ = exercise(client, setup, dual=False)
    step("security", "approve")
    def rotated(*args):
        raise console.HTTPException(409, "Account rotated")
    monkeypatch.setattr(gcp_accounts, "account_email", rotated)
    assert step("ops", "execute")["status"] == "held"
    assert not f.compute.requests


def test_verification_atomic_and_retry(client, setup, monkeypatch):
    _, _, f = setup
    step, observe, _ = exercise(client, setup, dual=False)
    step("security", "approve")
    case = step("ops", "execute")
    f.rehearsal.advance(31)
    f.policy.publish(case, f.rehearsal.now[0], f.compute.revision, value=False,
                     labels={"private_route": "primary"})
    step("ops", "verify", 503)
    with console.storage().transaction(write=False) as db:
        current = json.loads(db.execute("SELECT case_data FROM gcp_pilot_case").fetchone()[0])
        assert current == case
    assert observe(case, False, True)["status"] == "verified"


def test_workspace_image_disallows_standalone(monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setenv("EMBER_WORKSPACE_IMAGE", "1")
    monkeypatch.setenv("GCP_PILOT_LIVE_PROJECT", "owned-project-1")
    with pytest.raises(ValueError, match="Standalone live enrollment"):
        with TestClient(console.pilot.app):
            pass


def test_archive_refusal_loss_and_stop(client,setup):
    actors,body,f=setup
    f.archive.locked=False
    assert client.post(BASE+"/archive",headers=actors["admin"],json=CONFIG).status_code==409
    assert not f.archive.objects
    f.archive.locked=True
    step,_,call=exercise(client,setup,dual=False)
    step("security","approve")
    f.archive.offline=True
    step("ops","execute",503)
    call("admin","/stop",dict(confirm="STOP",reason="Storage outage"))
    assert not f.compute.requests
    f.archive.offline=False
    call("admin","/archive/check",{})
    assert b"global_stop" in b"".join(f.archive.objects.values())
    assert b"PRIVATE KEY" not in b"".join(f.archive.objects.values())
    assert client.get(BASE,headers=actors["admin"]).json()["archive"]["pending"]==0


def test_rewind_and_archive_divergence(client,setup):
    actors,body,f=setup
    step,_,call=exercise(client,setup,dual=False)
    step("security","approve")
    call("admin","/archive/check",{})
    with console.storage().transaction() as db:
        db.execute("UPDATE archive SET synced=0")
    call("admin","/archive/check",{})
    # A divergent event at the next offset must never be overwritten.
    name=console.gcp_archive.object_name(len(f.archive.objects)+1)
    f.archive.objects[name]=b"other history"
    step("ops","execute",503)
    assert f.archive.objects[name]==b"other history"
    assert not f.compute.requests


def test_archived_challenges_drive_independent_publishers(client,setup):
    import httpx
    from types import SimpleNamespace
    from app import gcp_observer as observer
    actors, body, f = setup
    step,_,call = exercise(client,setup,dual=False)
    feed = observer.Feed("scope-1")
    bucket = console.gcp_archive.Bucket(console.gcp_archive.Destination(**CONFIG))

    class Publisher:
        def call(self, method, url, **kwargs):
            if url.startswith("https://compute.googleapis.com"):
                params={k:[v] for k,v in kwargs.get("params",{}).items()}
                status, data=f.compute.verifier(method,httpx.URL(url).path,params,None)
                assert status==200
                return httpx.Response(200,json=data)
            if method=="GET":
                check="primary" if '"primary"' in kwargs["params"]["filter"] else "fallback"
                passed=check=="fallback" or len(f.compute.requests)!=1
                return httpx.Response(200,json={"timeSeries":[{
                    "metric":{"type":observer.UPTIME,"labels":{"check_id":check}},
                    "resource":{"labels":{"project_id":"observations"}},
                    "points":[{"value":{"boolValue":passed},"interval":{
                        "endTime":observer.timestamp(f.rehearsal.now[0])}}]}]})
            series=kwargs["json"]["timeSeries"]
            role=series[0]["metric"]["type"].split("/")[-1].split("_")[0]
            assert url==observer.MON+role+"-control/timeSeries"
            getattr(f,role).series=series
            return httpx.Response(200)

    def publish():
        call("admin","/archive/check",{})
        case=feed.update(bucket)
        for role in ("policy","health"):
            options=SimpleNamespace(scope="scope-1",role=role,destination=role+"-control",project=body["project"],
                policy=body["policy"],instance=body["instance"],uptime_project="observations",
                primary_check="primary",fallback_check="fallback")
            observer.publish(Publisher(),options,case,f.rehearsal.now[0])
        return step("ops","verify")

    f.rehearsal.advance(1)
    publish()
    step("security","approve")
    step("ops","execute")
    f.rehearsal.advance(31)
    assert publish()["status"]=="rollback_available"
    step("ops","recover")
    f.rehearsal.advance(31)
    assert publish()["status"]=="rolled_back"
    call("admin","/stop",dict(confirm="STOP",reason="End exercise"))
    call("admin","/archive/check",{})
    assert feed.update(bucket) is None and feed.stopped


def test_console_fences_inflight_and_survives_restart(client,setup):
    from concurrent.futures import ThreadPoolExecutor
    actors,_,f=setup
    step,_,call=exercise(client,setup,dual=False)
    step("security","approve")
    f.compute.pause_write=True
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending=pool.submit(step,"ops","execute")
        try:
            assert f.compute.dispatched.wait(5)
            stop=call("admin","/stop",dict(confirm="STOP",reason="Concurrent stop"))
            assert stop["inspect"]==["scope-1"] and stop["unconfirmed"]==[]
        finally:
            f.compute.proceed.set()
        assert pending.result(timeout=6)["status"]=="held"
    console.migrate()
    assert client.get(BASE,headers=actors["admin"]).json()["frozen"]
    assert len(f.compute.requests)==1 and "rules" not in f.compute.requests[0]


def test_console_lost_response_restart(client,setup):
    _,_,f=setup
    step,_,_=exercise(client,setup,dual=False)
    step("security","approve")
    f.compute.drop_response=True
    step("ops","execute",503)
    console.migrate()
    f.rehearsal.advance(11)
    step("ops","retry",409)
    assert step("ops","reconcile")["status"]=="verifying"
    assert len(f.compute.requests)==1


def test_no_dispatch_before_snapshot_readback(client,setup,monkeypatch):
    _,_,f=setup
    step,_,_=exercise(client,setup,dual=False)
    step("security","approve")
    write=f.archive.call
    def interrupt(method,url,**kw):
        if b'"event":"snapshot"' in kw.get("content",b""):
            raise OSError("Archive write failed")
        return write(method,url,**kw)
    monkeypatch.setattr(f.archive,"call",interrupt)
    step("ops","execute",503)
    step("ops","reconcile",409)
    assert not f.compute.requests
    monkeypatch.setattr(f.archive,"call",write)
    assert step("ops","retry")["status"]=="verifying"
    assert len(f.compute.requests)==1

@pytest.mark.parametrize("failure", ["stale","ambiguous","missing","wrong_target","partial"])
def test_uptime_requires_fresh_consistent_results(failure):
    from app import gcp_observer as observer
    from types import SimpleNamespace
    now = time.time()
    def series(value):
        return {"metric":{"type":observer.UPTIME,"labels":{"check_id":"primary"}},
                "resource":{"labels":{"project_id":"wrong" if failure=="wrong_target" else "checks"}},
                "points":[{"value":{"boolValue":value},"interval":{
                    "endTime":observer.timestamp(now-(130 if failure=="stale" else 1))}}]}
    data = {"timeSeries":[series(True)]}
    if failure == "ambiguous":
        data["timeSeries"].append(series(False))
    if failure == "missing":
        data["timeSeries"] = []
    if failure == "partial":
        data["nextPageToken"] = "more"
    client = SimpleNamespace(call=lambda *a,**kw:SimpleNamespace(json=lambda:data))
    with pytest.raises(observer.Unavailable):
        observer.uptime(client,"checks","primary",now-180,now)


def test_review_retire_rearm(client,setup,monkeypatch):
    actors,body,f=setup
    step,_,call=exercise(client,setup,dual=False)
    monkeypatch.setattr(console,"dispatch_enabled",lambda:False)
    step("security","approve")
    step("ops","execute",409)
    proposal=dict(scope=body["scope"],reviewer="owner",reason="CHG-400 key replacement")
    call("admin","/lifecycle",proposal,409)
    call("admin","/stop",dict(confirm="STOP",reason="rotate credentials"))
    call("admin","/lifecycle",{**proposal,"scope":""},409)
    for sid in ("scope-1",""):
        token=call("admin","/lifecycle",{**proposal,"scope":sid})
        choice=dict(**token,approve=True,confirm=sid or "REARM")
        call("admin","/lifecycle/decide",choice,403)
        call("security","/lifecycle/decide",choice,403)
        call("owner","/lifecycle/decide",choice)
        call("owner","/lifecycle/decide",choice,403)
    console.migrate()
    with console.storage().transaction(write=False) as db:
        assert "key" not in console.decrypt(db.execute("SELECT * FROM boundaries").fetchone())
    state=client.get(BASE,headers=actors["admin"]).json()
    assert not state["frozen"] and not state["live"]
    assert not client.get(BASE,headers=actors["ops"]).json()["scopes"]
    step("ops","request",403)
    assert not f.compute.requests

    f.compute.policy["description"]="aegis-live:scope-2:ready"
    replacement=dict(body,scope="scope-2",key=rsa.generate_private_key(
        public_exponent=65537,key_size=2048).private_bytes(
        serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode())
    reviewed=call("admin","/preview",replacement)
    call("admin","/register",dict(boundary=replacement,digest=reviewed["digest"]))
    current=client.get(BASE,headers=actors["ops"]).json()["scopes"]
    assert len(current)==1 and current[0]["review"]["scope"]["id"]=="scope-2"
    assert current[0]["case"] is None and not f.compute.requests


def test_sso_deprovision_during_approval(client,setup,provider):
    actors,body,f=setup
    state,login,_,_=provider
    state["groups"]=["Audit"]
    assert login().headers["location"].endswith("/diagnostics")
    name=client.get("/api/session").json()["principal"]
    assert name.startswith("oidc:")
    body["approvers"]=[name,"owner"]
    actors[name]={"Origin":"http://testserver"}
    step,_,_=exercise(client,setup)
    step(name,"approve")
    step("owner","approve")
    state["active"]=False
    step("ops","execute",409)
    assert not f.compute.requests
    assert client.get(BASE).status_code==401


def test_required_checklist_and_explicit_clear(client, setup, monkeypatch):
    actors, body, f = setup
    monkeypatch.setattr(console, "dispatch_enabled", lambda: False)
    step, _, call = exercise(client, setup)
    template = call("admin", "/templates", {"name":"Owner approval", "steps":["Check ownership"]})
    secondary = call("admin", "/templates", {"name":"Other", "steps":["Check service"]})
    setting = dict(scope=body["scope"], template_id=template["id"], version=0, reason="Require owner check")
    for name in ("ops", "owner", "security"):
        call(name, "/review-policy", setting, 403)
    call("admin", "/review-policy", setting, 409)
    step("owner", "reject", reason="Revise review policy")
    with monkeypatch.context() as local:
        local.setattr(console.resource_access, "resolve", lambda user: (None, {"remediation":{"scope-a"}, "approvals":set()}))
        call("admin", "/review-policy", setting, 403)
    for changes, status in [({"version":-1},422), ({"reason":"short"},422), ({"scope":"unknown"},409),
                            ({"template_id":"missing"},409), ({"reason":"Bad\nreason"},422)]:
        call("admin", "/review-policy", {**setting, **changes}, status)
    policy = call("admin", "/review-policy", setting)
    assert policy == dict(template_id=template["id"], version=1)
    call("admin", "/review-policy", {**setting,"template_id":secondary["id"]}, 409)
    console.migrate()
    def visible():
        return client.get(BASE, headers=actors["ops"]).json()["scopes"][0]
    assert visible()["policy"] == policy
    retire = f"/templates/{template['id']}/retire"
    call("admin", retire, {}, 409)
    request = dict(scope=body["scope"],action="request")
    pinned = dict(request, policy_version=1, template_id=template["id"])
    for payload in [request, {**pinned, "policy_version":0}, {**pinned,"template_id":""},
                    {**pinned, "template_id":secondary["id"]}]:
        call("ops", "/step", payload, 409)
    case = call("ops", "/step", pinned)
    assert case["review_policy"] == policy and case["checklist"] == template
    clear = {**setting,"version":1,"template_id":"","reason":"Owner requirement expired"}
    call("admin", "/review-policy", clear, 409)
    call("admin", retire, {}, 409)
    assert visible()["case"] == case
    call("owner", "/step", dict(scope=body["scope"],case_id=case["id"],action="reject",reason="Cancel change"))
    assert call("admin", "/review-policy", clear) == dict(version=2,template_id="")
    call("ops", "/step", pinned, 409)
    call("ops", "/step", request, 409)
    call("admin", retire, {})
    assert "checklist" not in call("ops", "/step", dict(request,policy_version=2))
    events = client.get(BASE+"/audit", headers=actors["admin"]).json()["events"]
    edits = [e["data"] for e in events if e["event"] == "review_policy"]
    assert [e["reason"] for e in edits] == [clear["reason"],setting["reason"]]
    assert edits[0]["previous"] == template["id"]
    assert not f.compute.requests


def test_stop_and_retirement_with_required_policy(client, setup, monkeypatch):
    actors, body, f = setup
    monkeypatch.setattr(console, "dispatch_enabled", lambda: False)
    step, _, call = exercise(client, setup)
    step("owner", "reject", reason="Add requirement")
    template = call("admin", "/templates", {"name":"Safe change","steps":["Check plan"]})
    policy = dict(scope=body["scope"], version=0, template_id=template["id"],reason="Require change plan")
    call("admin","/review-policy",policy)
    call("admin","/stop",dict(confirm="STOP",reason="Rotate credentials"))
    clear = {**policy,"version":1,"template_id":""}
    call("admin","/review-policy",clear,409)
    retire = f"/templates/{template['id']}/retire"
    call("admin", retire, {}, 409)
    for sid in (body["scope"],""):
        token = call("admin","/lifecycle",dict(scope=sid,reviewer="owner",reason="CHG-003 key replacement"))
        call("owner","/lifecycle/decide",dict(**token,approve=True,confirm=sid or "REARM"))
    call("admin","/review-policy",clear,409)
    call("admin",retire,{})
    assert not f.compute.requests


def test_template_history_disagreement_blocks_new_requests(client, setup, monkeypatch):
    monkeypatch.setattr(console, "dispatch_enabled", lambda: False)
    step, _, call = exercise(client, setup)
    step("owner", "reject", reason="Add requirement")
    template = call("admin", "/templates", {"name":"Safe change","steps":["Check plan"]})
    policy = dict(scope="scope-1", version=0, template_id=template["id"],reason="Require review")
    call("admin","/review-policy",policy)
    with console.storage().transaction() as db:
        db.execute("DROP TRIGGER prevent_review_templates_UPDATE")
        db.execute("UPDATE review_templates SET steps='[]'")
    call("ops","/step",dict(scope="scope-1",action="request",template_id=template["id"],policy_version=1),409)

def test_older_archive_loss_blocks_until_repaired(client,setup):
    actors, _, f = setup
    _, _, call = exercise(client,setup,dual=False)
    call("admin","/archive/check",{})
    first = console.gcp_archive.object_name(1)
    assert len(f.archive.objects)>1
    old = f.archive.objects.pop(first)
    for _ in range(10):
        response = client.post(BASE+"/archive/check",headers=actors["admin"],json={})
        if response.status_code==503:
            break
    assert response.status_code==503
    call("admin","/archive/check",{},503)
    assert first not in f.archive.objects
    assert client.get(BASE,headers=actors["admin"]).json()["archive"]["failed"]
    f.archive.objects[first] = old
    call("admin","/archive/check",{})
    assert not client.get(BASE,headers=actors["admin"]).json()["archive"]["failed"]
    assert not f.compute.requests
