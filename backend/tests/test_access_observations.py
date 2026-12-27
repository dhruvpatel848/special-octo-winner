import json
from types import SimpleNamespace
from datetime import timedelta
import pytest

from app import access_observations as logs, cloud_sources, connections
from app.connection_http import ConnectionFailure
from app.db import session_scope, utcnow


def test_only_recognized_decisions():
    event = dict(eventSource="service",eventName="Read",userIdentity={"type":"Role"},eventType="AwsApiCall")
    assert logs.aws_outcome(json.dumps(event))=="iam_success"
    assert logs.aws_outcome(json.dumps(dict(event,errorCode="AccessDenied")))=="iam_denied"
    assert logs.aws_outcome(json.dumps(dict(event,errorCode="Throttling")))=="unclassified"
    assert logs.aws_outcome("{oops")=="unclassified"
    record = "2 123456789012 eni-123 10.0.0.1 10.0.0.2 443 111 6 1 2 3 4 REJECT "
    assert logs.aws_outcome(record+"OK")=="network_denied"
    assert logs.aws_outcome(record+"SKIPDATA")=="unclassified"
    audit = {"@type":"type.googleapis.com/google.cloud.audit.AuditLog","authorizationInfo":[{"granted":True}]}
    assert logs.google_outcome({"protoPayload":audit})=="iam_success"
    assert logs.google_outcome({"protoPayload":dict(audit,status={"code":13})})=="unclassified"
    assert logs.google_outcome({"protoPayload":dict(audit,status={"code":7})})=="iam_denied"
    assert logs.google_outcome({"logName":"projects/p/logs/compute.googleapis.com%2Ffirewall",
                                "jsonPayload":{"disposition":"DENIED"}})=="network_denied"


@pytest.mark.parametrize("provider",logs.LABELS)
def test_log_sources_reject_other_hosts(provider):
    with pytest.raises(ConnectionFailure):
        cloud_sources.validate(SimpleNamespace(provider=provider,url="https://other.example.com",auth="Bearer"))


def test_complete_window_only():
    cfg = SimpleNamespace(provider="aws_logs",url="https://logs.us-east-1.amazonaws.com/~aws~vpc")
    def request(method,path,body):
        assert body["logGroupName"]=="/aws/vpc" and body["endTime"]-body["startTime"]==3600000
        if body.get("nextToken")=="second":
            return {"events":[{"message":"unrecognized"}]}
        return {"events":[],"nextToken":"second"}
    assert logs.download(cfg,request)=={"unclassified":1}
    with pytest.raises(ConnectionFailure):
        logs.download(cfg,lambda *args:{"events":[],"nextToken":"loop"})
    with pytest.raises(ConnectionFailure):
        logs.download(SimpleNamespace(provider="azure_logs"),lambda *a,**k:{"error":{"code":"PartialError"}})


def test_access_snapshot_replaces_counts(client):
    now = utcnow()
    with session_scope() as db:
        try:
            cfg = connections.Source(id="log-test",provider="gcp_logs",name="log-test",url="test",auth="Bearer",
                                     credential="private",username="",enabled=True,interval=1,revision=1,last_success=now)
            db.add(cfg)
            db.flush()
            for n in (10,2):
                connections.persist(db,cfg,False,{"iam_denied":n},now)
                db.flush()
            def summary(time):
                return next(s for s in logs.summary(db,connections.Source,time) if s["name"]=="log-test")
            result = summary(now)
            assert result["counts"]=={"iam_denied":2} and result["state"]=="Synced"
            assert "private" not in str(result)
            assert summary(now+timedelta(minutes=12))["state"]=="Stale"
            cfg.error="Service unavailable"
            assert summary(now)["state"]=="Failed"
        finally:
            db.rollback()


def test_recent_closed_alerts_cannot_displace_open_queue(client):
    from app.db import Alert
    now = utcnow()
    source = "test-access-observations-queue"
    try:
        with session_scope() as db:
            for i in range(7):
                db.add(Alert(id=f"{source}-{i}",source=source,rule="audit",title="Test",confidence=1,tactic="",technique="",
                             ts=now-timedelta(seconds=7-i),severity="critical" if i==0 else "low",
                             status="new" if i==0 else "closed"))
        result = client.get("/api/soc/executive").json()
        assert any(r["id"]==source+"-0" for r in result["investigation_table"])
        assert all(r["status"]!="Closed" for r in result["investigation_table"])
        assert result["recent_investigations"][0]["id"]==source+"-6"
    finally:
        with session_scope() as db:
            db.query(Alert).filter_by(source=source).delete()
