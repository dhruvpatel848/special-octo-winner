from datetime import timedelta
from unittest.mock import patch

import pytest

from app import connections
from app.db import Alert, Asset, session_scope, utcnow
from app.host import detect, monitor, probe


def test_readiness_redacts_storage_failure(client):
    assert client.get("/readyz").json()=={"status":"ready"}
    with patch("app.access.session_scope", side_effect=RuntimeError("private")):
        response=client.get("/readyz")
        assert response.status_code==503 and response.json()=={"status":"unavailable"}
        assert client.get("/healthz").status_code==200


def test_socket_denial_is_not_empty_inventory(monkeypatch):
    monkeypatch.setattr(probe, "process_table", lambda: {})
    with patch.object(probe.psutil,"net_connections",side_effect=probe.psutil.AccessDenied()):
        with pytest.raises(probe.psutil.AccessDenied):
            detect.collect()


def test_interrupted_samples_preserve_triage(client):
    finding=dict(key="integrity-probe", rule="integrity", title="Check", asset_id=None,
                 severity="medium", confidence=.75, tactic="", technique="", evidence={"port":123})
    try:
        monitor._sync_alerts([finding], False)
        with session_scope() as db:
            row=db.query(Alert).filter_by(rule="integrity").one()
            row.status="triaged"
            aid=row.id
        for _ in range(100):
            monitor._sync_alerts([], False)
            with session_scope() as db:
                row=db.get(Alert,aid)
                assert row.status=="triaged" and row.evidence["unconfirmed_since"]
            monitor._sync_alerts([finding], False)
            with session_scope() as db:
                row=db.get(Alert,aid)
                assert row.status=="triaged" and row.evidence==finding["evidence"]
    finally:
        with session_scope() as db:
            db.query(Alert).filter_by(rule="integrity").delete()


def test_inventory_withdrawal_is_scoped(client):
    with session_scope() as db:
        try:
            for key in ("first", "second"):
                cfg=connections.Source(id=key,provider="aws",name=key)
                connections.persist(db,cfg,True,{"vm":{"hostname":key,"_cloud_keys":[key]}},utcnow())
            connections.persist(db,cfg,True,{},utcnow())
            db.flush()
            assert "cloud_keys" not in db.query(Asset).filter_by(hostname="second").one().software
            assert db.query(Asset).filter_by(hostname="first").one().software["cloud_keys"]==["first"]
        finally:
            db.rollback()


def test_overdue_and_expired_leases():
    now=utcnow()
    cfg=connections.Source(enabled=True, interval=1, next_run=now)
    assert cfg.collection_status(now)=="Pending"
    assert cfg.collection_status(now+timedelta(minutes=1))=="Overdue"
    cfg.lease, cfg.expires="lease",now
    assert cfg.collection_status(now)=="Interrupted"


def test_alert_history_is_idempotent_and_versioned(client):
    from app.feeds import Incoming
    cfg=connections.Source(id="integrity-source",name="Provider",provider="defender")
    key="EXT-"+connections.digest(cfg.id+":ext")
    try:
        for severity in ("low","low","high","low"):
            event=Incoming(event_id="ext",title="Notice",severity=severity,confidence=.5,rule="test")
            with session_scope() as db:
                connections.persist(db,cfg,False,{"ext":(event,{},None)},utcnow())
        url=f"/api/alerts/{key}/observations"
        history=client.get(url).json()
        assert [r["revision"] for r in history]==[3,2,1]
        assert [r["observation"]["fields"]["severity"] for r in history]==["low","high","low"]
        assert client.get(url+"?before=3").json()==history[1:]
    finally:
        with session_scope() as db:
            db.query(connections.ObservationRevision).filter_by(alert=key).delete()
            db.query(Alert).filter_by(id=key).delete()
